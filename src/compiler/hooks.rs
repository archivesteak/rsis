//! External compiler build hooks: `!packhdr`, `!uninstfinalize`, and `!finalize`.
//!
//! Uses zero `unsafe` code and preserves exact Windows `COMSPEC /C IF 1==1 ...` quoting semantics.

use std::path::{Path, PathBuf};
use std::process::Command;
use std::sync::atomic::{AtomicU64, Ordering};

use rsis_core::pak::OVERLAY_ALIGNMENT;

use crate::compiler::error::CompileError;
use crate::compiler::options::{FinalizeHook, PackHdrHook};

static NEXT_HOOK_TEMP_ID: AtomicU64 = AtomicU64::new(1);

const HOOK_TARGET_ENV: &str = "__RSIS_HOOK_TARGET";

/// RAII cleanup guard ensuring temporary hook files are always removed (or restored if they
/// pre-existed) on exit or error.
pub(crate) struct TempFileGuard {
    path: PathBuf,
    restore_bytes: Option<Vec<u8>>,
}

impl TempFileGuard {
    pub(crate) fn new(path: PathBuf) -> Self {
        Self {
            path,
            restore_bytes: None,
        }
    }

    pub(crate) fn with_restore(path: PathBuf, restore_bytes: Option<Vec<u8>>) -> Self {
        Self {
            path,
            restore_bytes,
        }
    }

    pub(crate) fn path(&self) -> &Path {
        &self.path
    }
}

impl Drop for TempFileGuard {
    fn drop(&mut self) {
        match &self.restore_bytes {
            Some(bytes) => {
                let _ = std::fs::write(&self.path, bytes);
            }
            None => {
                let _ = std::fs::remove_file(&self.path);
            }
        }
    }
}

/// Expand `%1` references in a shell hook command template to reference `env_var` safely
/// according to the active shell quoting context so spaces and shell metacharacters
/// (`&`, `|`, `^`, `%VAR%`, `$`, `` ` ``, `\`, `"`, `'`) cannot break parsing or inject commands.
fn expand_hook_template(template: &str, env_var: &str, is_windows: bool) -> String {
    let mut out = String::with_capacity(template.len() + 32);
    let bytes = template.as_bytes();
    let mut i = 0usize;
    let mut in_double = false;
    let mut in_single = false;

    while i < bytes.len() {
        let ch = template[i..].chars().next().unwrap();
        let ch_len = ch.len_utf8();

        if !is_windows && ch == '\\' && !in_single && i + 1 < bytes.len() {
            let next = template[i + 1..].chars().next().unwrap();
            out.push(ch);
            out.push(next);
            i += 1 + next.len_utf8();
            continue;
        }

        if ch == '%' && i + 1 < bytes.len() && bytes[i + 1] == b'1' {
            if is_windows {
                if in_double {
                    out.push('%');
                    out.push_str(env_var);
                    out.push('%');
                } else {
                    out.push('"');
                    out.push('%');
                    out.push_str(env_var);
                    out.push('%');
                    out.push('"');
                }
            } else if in_double {
                out.push('$');
                out.push_str(env_var);
            } else if in_single {
                out.push_str("'\"$");
                out.push_str(env_var);
                out.push_str("\"'");
            } else {
                out.push_str("\"$");
                out.push_str(env_var);
                out.push('"');
            }
            i += 2;
            continue;
        }

        if ch == '"' && !in_single {
            in_double = !in_double;
        } else if ch == '\'' && !in_double && !is_windows {
            in_single = !in_single;
        }
        out.push(ch);
        i += ch_len;
    }

    out
}

fn format_target_arg(is_windows: bool) -> String {
    if is_windows {
        format!("\"%{HOOK_TARGET_ENV}%\"")
    } else {
        format!("\"${HOOK_TARGET_ENV}\"")
    }
}

fn write_file_atomic(path: &Path, bytes: &[u8]) -> std::io::Result<()> {
    let parent = path.parent().filter(|p| !p.as_os_str().is_empty());
    let tmp_name = format!(
        ".rsis_packhdr_tmp_{}_{}",
        std::process::id(),
        NEXT_HOOK_TEMP_ID.fetch_add(1, Ordering::Relaxed)
    );
    let tmp_path = match parent {
        Some(dir) => dir.join(tmp_name),
        None => PathBuf::from(tmp_name),
    };
    if let Err(err) = std::fs::write(&tmp_path, bytes) {
        let _ = std::fs::remove_file(&tmp_path);
        return Err(err);
    }
    if std::fs::rename(&tmp_path, path).is_ok() {
        return Ok(());
    }
    let res = std::fs::copy(&tmp_path, path).map(|_| ());
    let _ = std::fs::remove_file(&tmp_path);
    res
}

/// Generate a collision-free temporary file path in the system temp directory.
pub(crate) fn make_unique_temp_path(prefix: &str, ext: &str) -> PathBuf {
    let seq = NEXT_HOOK_TEMP_ID.fetch_add(1, Ordering::Relaxed);
    let pid = std::process::id();
    std::env::temp_dir().join(format!("{prefix}_{pid}_{seq}.{ext}"))
}

/// Execute a `!packhdr` hook on the patched stub PE bytes, re-read the packed stub,
/// delete the temporary file, and pad the resulting bytes to `OVERLAY_ALIGNMENT` (512 bytes).
pub(crate) fn run_pack_hdr_hook(
    pe_bytes_padded: Vec<u8>,
    hook: &PackHdrHook,
    hook_cwd: Option<&Path>,
    warnings: &mut Vec<String>,
) -> Result<Vec<u8>, CompileError> {
    if hook.command.trim().is_empty() {
        return Ok(pe_bytes_padded);
    }

    let explicit_temp = !hook.temp_file.trim().is_empty();
    let pack_path = if explicit_temp {
        let p = PathBuf::from(&hook.temp_file);
        if p.is_relative() {
            match hook_cwd {
                Some(cwd) => cwd.join(p),
                None => p,
            }
        } else {
            p
        }
    } else {
        make_unique_temp_path("rsis_packhdr", "exe")
    };

    if explicit_temp {
        if let Some(parent) = pack_path.parent() {
            if !parent.as_os_str().is_empty() {
                std::fs::create_dir_all(parent).map_err(|err| {
                    CompileError::io(
                        format!(
                            "creating directory '{}' for !packhdr temporary file",
                            parent.display()
                        ),
                        err,
                    )
                })?;
            }
        }
    }

    let restore_bytes = if explicit_temp && pack_path.exists() {
        Some(std::fs::read(&pack_path).map_err(|err| {
            CompileError::io(
                format!(
                    "backing up existing file '{}' for !packhdr",
                    pack_path.display()
                ),
                err,
            )
        })?)
    } else {
        None
    };

    let guard = TempFileGuard::with_restore(pack_path, restore_bytes);
    write_file_atomic(guard.path(), &pe_bytes_padded).map_err(|err| {
        CompileError::io(
            format!(
                "writing temporary stub PE '{}' for !packhdr",
                guard.path().display()
            ),
            err,
        )
    })?;

    let is_windows = cfg!(windows);
    let expanded_cmd = if hook.command.contains("%1") {
        expand_hook_template(&hook.command, HOOK_TARGET_ENV, is_windows)
    } else if !explicit_temp {
        format!("{} {}", hook.command, format_target_arg(is_windows))
    } else {
        hook.command.clone()
    };
    let display_cmd = hook.command.replace("%1", &guard.path().to_string_lossy());

    let (exit_code, stderr) =
        run_shell_command_with_target(&expanded_cmd, hook_cwd, Some(guard.path())).map_err(
            |err| CompileError::HookFailed {
                kind: "PackHdr",
                command: display_cmd.clone(),
                exit_code: None,
                detail: format!("failed to launch command: {err}"),
            },
        )?;

    if exit_code != 0 {
        let trimmed_err = stderr.trim();
        let mut msg = format!(
            "Packer returned {exit_code}, \"{}\" might still be unpacked",
            guard.path().display()
        );
        if !trimmed_err.is_empty() {
            msg.push_str(": ");
            msg.push_str(trimmed_err);
        }
        warnings.push(msg);
    }

    let mut packed = std::fs::read(guard.path()).map_err(|err| CompileError::HookFailed {
        kind: "PackHdr",
        command: display_cmd.clone(),
        exit_code: Some(exit_code),
        detail: format!(
            "reading packed stub PE '{}' failed: {err}",
            guard.path().display()
        ),
    })?;
    drop(guard);

    if packed.is_empty() {
        return Err(CompileError::HookFailed {
            kind: "PackHdr",
            command: display_cmd,
            exit_code: Some(exit_code),
            detail: "packed stub PE file is empty".to_string(),
        });
    }

    // Align packed stub PE to 512-byte RSISPAK overlay boundary.
    let align = OVERLAY_ALIGNMENT as usize;
    let rem = packed.len() % align;
    if rem != 0 {
        packed.resize(packed.len() + (align - rem), 0);
    }

    Ok(packed)
}

/// Execute an ordered list of `!finalize` or `!uninstfinalize` hooks against `target_path`.
///
/// Replaces every `%1` occurrence in each command template with `target_path` and checks the
/// child exit code against `hook.cmp_op` and `hook.cmp_val`.
pub(crate) fn run_finalize_hooks(
    kind: &'static str,
    hooks: &[FinalizeHook],
    target_path: &Path,
    hook_cwd: Option<&Path>,
) -> Result<(), CompileError> {
    let target_str = target_path.to_string_lossy();
    let is_windows = cfg!(windows);

    for hook in hooks {
        let expanded_cmd = expand_hook_template(&hook.command, HOOK_TARGET_ENV, is_windows);
        let display_cmd = hook.command.replace("%1", &target_str);
        let (exit_code, stderr) =
            run_shell_command_with_target(&expanded_cmd, hook_cwd, Some(target_path)).map_err(
                |err| CompileError::HookFailed {
                    kind,
                    command: display_cmd.clone(),
                    exit_code: None,
                    detail: format!("failed to launch command: {err}"),
                },
            )?;

        if !hook.cmp_op.check(exit_code, hook.cmp_val) {
            let mut detail = format!(
                "returned {exit_code}, failed check '{} {}'",
                hook.cmp_op.as_str(),
                hook.cmp_val
            );
            let trimmed = stderr.trim();
            if !trimmed.is_empty() {
                detail.push_str(": ");
                detail.push_str(trimmed);
            }
            return Err(CompileError::HookFailed {
                kind,
                command: display_cmd,
                exit_code: Some(exit_code),
                detail,
            });
        }
    }

    Ok(())
}

/// Execute a shell command on Windows via `COMSPEC /V:OFF /C IF 1==1 <command>` using `raw_arg`
/// so `cmd.exe` never strips surrounding quotes when both executable and arguments are quoted,
/// and delayed expansion cannot corrupt `!` in paths.
#[cfg(windows)]
fn run_shell_command_with_target(
    command: &str,
    cwd: Option<&Path>,
    target: Option<&Path>,
) -> std::io::Result<(i32, String)> {
    use std::os::windows::process::CommandExt;

    if command.trim().is_empty() {
        return Ok((1, String::new()));
    }
    let comspec = std::env::var_os("COMSPEC").unwrap_or_else(|| "cmd.exe".into());
    let mut cmd = Command::new(comspec);
    cmd.raw_arg("/V:OFF");
    cmd.raw_arg("/C");
    cmd.raw_arg(format!("IF 1==1 {command}"));
    if let Some(dir) = cwd {
        cmd.current_dir(dir);
    }
    if let Some(t) = target {
        cmd.env(HOOK_TARGET_ENV, t);
    }
    let output = cmd.output()?;
    let code = output.status.code().unwrap_or(-1);
    let stderr = String::from_utf8_lossy(&output.stderr).into_owned();
    Ok((code, stderr))
}

/// Execute a shell command via `sh -c` on non-Windows platforms.
#[cfg(not(windows))]
fn run_shell_command_with_target(
    command: &str,
    cwd: Option<&Path>,
    target: Option<&Path>,
) -> std::io::Result<(i32, String)> {
    if command.trim().is_empty() {
        return Ok((1, String::new()));
    }
    let mut cmd = Command::new("sh");
    cmd.arg("-c").arg(command);
    if let Some(dir) = cwd {
        cmd.current_dir(dir);
    }
    if let Some(t) = target {
        cmd.env(HOOK_TARGET_ENV, t);
    }
    let output = cmd.output()?;
    let code = output.status.code().unwrap_or(-1);
    let stderr = String::from_utf8_lossy(&output.stderr).into_owned();
    Ok((code, stderr))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn expand_hook_template_respects_quotes_and_uses_env_var() {
        assert_eq!(
            expand_hook_template("tool %1", HOOK_TARGET_ENV, true),
            "tool \"%__RSIS_HOOK_TARGET%\""
        );
        assert_eq!(
            expand_hook_template("tool \"%1\"", HOOK_TARGET_ENV, true),
            "tool \"%__RSIS_HOOK_TARGET%\""
        );
        assert_eq!(
            expand_hook_template("tool %1", HOOK_TARGET_ENV, false),
            "tool \"$__RSIS_HOOK_TARGET\""
        );
        assert_eq!(
            expand_hook_template("tool \"%1\"", HOOK_TARGET_ENV, false),
            "tool \"$__RSIS_HOOK_TARGET\""
        );
        assert_eq!(
            expand_hook_template("tool '%1'", HOOK_TARGET_ENV, false),
            "tool ''\"$__RSIS_HOOK_TARGET\"''"
        );
    }

    #[test]
    fn packhdr_preserves_preexisting_file_and_reports_stderr() {
        let path = make_unique_temp_path("rsis_packhdr_preexist", "bin");
        let original = b"ORIGINAL_USER_DATA".to_vec();
        std::fs::write(&path, &original).unwrap();
        let hook = PackHdrHook {
            temp_file: path.to_string_lossy().into_owned(),
            #[cfg(windows)]
            command: "cmd /c echo packer_boom 1>&2 && exit /b 3".to_string(),
            #[cfg(not(windows))]
            command: "echo packer_boom >&2; exit 3".to_string(),
        };
        let mut warnings = Vec::new();
        let pe = vec![0x4Du8, 0x5Au8, 0, 0];
        let _packed = run_pack_hdr_hook(pe, &hook, None, &mut warnings).expect("packhdr runs");
        assert!(
            warnings.iter().any(|w| w.contains("packer_boom")),
            "expected stderr in warning, got {warnings:?}"
        );
        assert_eq!(
            std::fs::read(&path).expect("pre-existing file must still exist"),
            original,
            "pre-existing explicit !packhdr file must be restored, not deleted"
        );
        let _ = std::fs::remove_file(&path);
    }
}
