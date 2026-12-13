//! External compiler build hooks: `!packhdr`, `!uninstfinalize`, and `!finalize`.
//!
//! Faithfully mirrors `CEXEBuild::pack_exe_header` (`ref/nsis/Source/build.cpp:2557-2591`),
//! `CEXEBuild::run_postbuild_cmds` (`build.cpp:4196-4243`), and `sane_system`
//! (`ref/nsis/Source/util.cpp:1220-1255`) using zero `unsafe` code.

use std::path::{Path, PathBuf};
use std::process::Command;
use std::sync::atomic::{AtomicU64, Ordering};

use crate::format::overlay::OVERLAY_ALIGNMENT;

use crate::compiler::error::CompileError;
use crate::compiler::options::{FinalizeHook, PackHdrHook};

static NEXT_HOOK_TEMP_ID: AtomicU64 = AtomicU64::new(1);

/// RAII cleanup guard ensuring temporary hook files are always removed on exit or error.
pub(crate) struct TempFileGuard {
    path: PathBuf,
}

impl TempFileGuard {
    pub(crate) fn new(path: PathBuf) -> Self {
        Self { path }
    }

    pub(crate) fn path(&self) -> &Path {
        &self.path
    }
}

impl Drop for TempFileGuard {
    fn drop(&mut self) {
        let _ = std::fs::remove_file(&self.path);
    }
}

/// Generate a collision-free temporary file path in the system temp directory.
pub(crate) fn make_unique_temp_path(prefix: &str, ext: &str) -> PathBuf {
    let seq = NEXT_HOOK_TEMP_ID.fetch_add(1, Ordering::Relaxed);
    let pid = std::process::id();
    std::env::temp_dir().join(format!("{prefix}_{pid}_{seq}.{ext}"))
}

/// Execute a `!packhdr` hook on the patched stub PE bytes, re-read the packed stub,
/// delete the temporary file, and pad the resulting bytes to `OVERLAY_ALIGNMENT` (512 bytes).
///
/// Mirrors `CEXEBuild::pack_exe_header` (`ref/nsis/Source/build.cpp:2557-2591`) and
/// `CEXEBuild::update_exehead` (`build.cpp:4126-4154`).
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

    std::fs::write(&pack_path, &pe_bytes_padded).map_err(|err| {
        CompileError::io(
            format!(
                "writing temporary stub PE '{}' for !packhdr",
                pack_path.display()
            ),
            err,
        )
    })?;
    let guard = TempFileGuard::new(pack_path);

    let path_str = guard.path().to_string_lossy();
    let expanded_cmd = if hook.command.contains("%1") {
        hook.command.replace("%1", &path_str)
    } else if !explicit_temp {
        format!("{} \"{path_str}\"", hook.command)
    } else {
        // Exact upstream NSIS `!packhdr "exehead.tmp" "upx exehead.tmp"` semantics:
        // the command already references `temp_file`.
        hook.command.clone()
    };

    let (exit_code, _stderr) = run_shell_command(&expanded_cmd, hook_cwd).map_err(|err| {
        CompileError::HookFailed {
            kind: "PackHdr",
            command: expanded_cmd.clone(),
            exit_code: None,
            detail: format!("failed to launch command: {err}"),
        }
    })?;

    if exit_code != 0 {
        // Exact `DW_PACKHDR_RETNONZERO` warning (`ref/nsis/Source/build.cpp:2578-2579`).
        warnings.push(format!(
            "Packer returned {exit_code}, \"{}\" might still be unpacked",
            guard.path().display()
        ));
    }

    let mut packed = std::fs::read(guard.path()).map_err(|err| CompileError::HookFailed {
        kind: "PackHdr",
        command: expanded_cmd.clone(),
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
            command: expanded_cmd,
            exit_code: Some(exit_code),
            detail: "packed stub PE file is empty".to_string(),
        });
    }

    // Align packed stub PE to 512-byte NSIS overlay boundary (`build.cpp:4144-4153`).
    let rem = packed.len() % OVERLAY_ALIGNMENT;
    if rem != 0 {
        packed.resize(packed.len() + (OVERLAY_ALIGNMENT - rem), 0);
    }

    Ok(packed)
}

/// Execute an ordered list of `!finalize` or `!uninstfinalize` hooks against `target_path`.
///
/// Replaces every `%1` occurrence in each command template with `target_path` and checks the
/// child exit code against `hook.cmp_op` and `hook.cmp_val` (`ref/nsis/Source/build.cpp:4196-4243`).
pub(crate) fn run_finalize_hooks(
    kind: &'static str,
    hooks: &[FinalizeHook],
    target_path: &Path,
    hook_cwd: Option<&Path>,
) -> Result<(), CompileError> {
    let target_str = target_path.to_string_lossy();

    for hook in hooks {
        let expanded_cmd = hook.command.replace("%1", &target_str);
        let (exit_code, stderr) = run_shell_command(&expanded_cmd, hook_cwd).map_err(|err| {
            CompileError::HookFailed {
                kind,
                command: expanded_cmd.clone(),
                exit_code: None,
                detail: format!("failed to launch command: {err}"),
            }
        })?;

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
                command: expanded_cmd,
                exit_code: Some(exit_code),
                detail,
            });
        }
    }

    Ok(())
}

/// Execute a shell command matching NSIS `sane_system` (`ref/nsis/Source/util.cpp:1220-1255`).
///
/// On Windows, uses `COMSPEC /C IF 1==1 <command>` via `CommandExt::raw_arg` so `cmd.exe`
/// never strips surrounding quotes when both the executable and arguments are quoted.
#[cfg(windows)]
fn run_shell_command(command: &str, cwd: Option<&Path>) -> std::io::Result<(i32, String)> {
    use std::os::windows::process::CommandExt;

    if command.trim().is_empty() {
        return Ok((1, String::new()));
    }
    let comspec = std::env::var_os("COMSPEC").unwrap_or_else(|| "cmd.exe".into());
    let mut cmd = Command::new(comspec);
    cmd.raw_arg("/C");
    cmd.raw_arg(format!("IF 1==1 {command}"));
    if let Some(dir) = cwd {
        cmd.current_dir(dir);
    }
    let output = cmd.output()?;
    let code = output.status.code().unwrap_or(-1);
    let stderr = String::from_utf8_lossy(&output.stderr).into_owned();
    Ok((code, stderr))
}

/// Execute a shell command via `sh -c` on non-Windows platforms.
#[cfg(not(windows))]
fn run_shell_command(command: &str, cwd: Option<&Path>) -> std::io::Result<(i32, String)> {
    if command.trim().is_empty() {
        return Ok((1, String::new()));
    }
    let mut cmd = Command::new("sh");
    cmd.arg("-c").arg(command);
    if let Some(dir) = cwd {
        cmd.current_dir(dir);
    }
    let output = cmd.output()?;
    let code = output.status.code().unwrap_or(-1);
    let stderr = String::from_utf8_lossy(&output.stderr).into_owned();
    Ok((code, stderr))
}
