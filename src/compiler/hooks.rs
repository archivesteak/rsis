//! External compiler build hooks: `!packhdr`, `!uninstfinalize`, and `!finalize`.
//!
//! Uses zero `unsafe` code and preserves exact Windows `COMSPEC /C IF 1==1 ...` quoting semantics.

use std::collections::hash_map::RandomState;
use std::fs::{File, OpenOptions};
use std::hash::{BuildHasher, Hasher};
use std::io::Write;
use std::path::{Path, PathBuf};
use std::process::Command;
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::{SystemTime, UNIX_EPOCH};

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

fn temp_entropy_u64(seq: u64) -> u64 {
    let mut hasher = RandomState::new().build_hasher();
    hasher.write_u32(std::process::id());
    hasher.write_u64(seq);
    if let Ok(dur) = SystemTime::now().duration_since(UNIX_EPOCH) {
        hasher.write_u128(dur.as_nanos());
    }
    hasher.finish()
}

/// Atomically creates a brand-new uniquely named file (`create_new(true)`) inside `dir` using
/// unpredictable OS-seeded entropy so concurrent or adversarial processes cannot pre-create or
/// symlink-squat the temporary path.
pub(crate) fn create_unique_temp_file(
    dir: &Path,
    prefix: &str,
    ext: &str,
) -> std::io::Result<(PathBuf, File)> {
    let pid = std::process::id();
    for _ in 0..128 {
        let seq = NEXT_HOOK_TEMP_ID.fetch_add(1, Ordering::Relaxed);
        let rand = temp_entropy_u64(seq);
        let name = if ext.is_empty() {
            format!("{prefix}_{pid}_{seq}_{rand:016x}")
        } else {
            format!("{prefix}_{pid}_{seq}_{rand:016x}.{ext}")
        };
        let path = if dir.as_os_str().is_empty() {
            PathBuf::from(name)
        } else {
            dir.join(name)
        };
        match OpenOptions::new().write(true).create_new(true).open(&path) {
            Ok(file) => return Ok((path, file)),
            Err(err) if err.kind() == std::io::ErrorKind::AlreadyExists => continue,
            Err(err) => return Err(err),
        }
    }
    Err(std::io::Error::new(
        std::io::ErrorKind::AlreadyExists,
        "exhausted retries creating unique temporary file",
    ))
}

fn write_file_atomic(path: &Path, bytes: &[u8]) -> std::io::Result<()> {
    let parent = path
        .parent()
        .filter(|p| !p.as_os_str().is_empty())
        .unwrap_or_else(|| Path::new("."));
    let (tmp_path, mut tmp_file) = create_unique_temp_file(parent, ".rsis_packhdr_tmp", "tmp")?;
    let write_res = tmp_file.write_all(bytes).and_then(|()| tmp_file.flush());
    drop(tmp_file);
    if let Err(err) = write_res {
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
    let guard = if explicit_temp {
        let p = PathBuf::from(&hook.temp_file);
        let pack_path = if p.is_relative() {
            match hook_cwd {
                Some(cwd) => cwd.join(p),
                None => p,
            }
        } else {
            p
        };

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

        let restore_bytes = if pack_path.exists() {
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
        guard
    } else {
        let (tmp_path, mut tmp_file) =
            create_unique_temp_file(&std::env::temp_dir(), "rsis_packhdr", "exe").map_err(
                |err| {
                    CompileError::io("creating temporary stub PE file for !packhdr", err)
                },
            )?;
        let guard = TempFileGuard::new(tmp_path);
        tmp_file
            .write_all(&pe_bytes_padded)
            .and_then(|()| tmp_file.flush())
            .map_err(|err| {
                CompileError::io(
                    format!(
                        "writing temporary stub PE '{}' for !packhdr",
                        guard.path().display()
                    ),
                    err,
                )
            })?;
        drop(tmp_file);
        guard
    };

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

    if let Err(err) = pe_rs::PeHeaders::parse(&packed) {
        return Err(CompileError::HookFailed {
            kind: "PackHdr",
            command: display_cmd,
            exit_code: Some(exit_code),
            detail: format!("packed stub is not a valid PE executable: {err}"),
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

    fn minimal_valid_pe64() -> Vec<u8> {
        let mut pe = vec![0u8; 512];
        pe[0..2].copy_from_slice(b"MZ");
        pe[60..64].copy_from_slice(&0x80u32.to_le_bytes());
        pe[0x80..0x84].copy_from_slice(b"PE\0\0");
        pe[0x84..0x86].copy_from_slice(&0x8664u16.to_le_bytes()); // AMD64
        pe[0x86..0x88].copy_from_slice(&1u16.to_le_bytes()); // 1 section
        pe[0x94..0x96].copy_from_slice(&0x00F0u16.to_le_bytes()); // SizeOfOptionalHeader
        pe[0x96..0x98].copy_from_slice(&0x0022u16.to_le_bytes());
        pe[0x98..0x9A].copy_from_slice(&0x020Bu16.to_le_bytes()); // PE32+
        pe[0xB8..0xBC].copy_from_slice(&0x1000u32.to_le_bytes()); // SectionAlignment
        pe[0xBC..0xC0].copy_from_slice(&0x200u32.to_le_bytes()); // FileAlignment
        pe[0xD0..0xD4].copy_from_slice(&0x2000u32.to_le_bytes()); // SizeOfImage
        pe[0xD4..0xD8].copy_from_slice(&0x200u32.to_le_bytes()); // SizeOfHeaders
        pe[0x104..0x108].copy_from_slice(&16u32.to_le_bytes()); // NumberOfRvaAndSizes
        // Section 0 header at 0x80 + 24 + 0xF0 = 0x188
        pe[0x188..0x18E].copy_from_slice(b".text\0");
        pe[0x190..0x194].copy_from_slice(&0x100u32.to_le_bytes());
        pe[0x194..0x198].copy_from_slice(&0x1000u32.to_le_bytes());
        pe[0x198..0x19C].copy_from_slice(&0x0u32.to_le_bytes());
        pe[0x19C..0x1A0].copy_from_slice(&0x0u32.to_le_bytes());
        pe
    }

    #[test]
    fn packhdr_preserves_preexisting_file_and_reports_stderr() {
        let (path, mut f) =
            create_unique_temp_file(&std::env::temp_dir(), "rsis_packhdr_preexist", "bin")
                .expect("create temp");
        let original = b"ORIGINAL_USER_DATA".to_vec();
        f.write_all(&original).unwrap();
        drop(f);
        let hook = PackHdrHook {
            temp_file: path.to_string_lossy().into_owned(),
            #[cfg(windows)]
            command: "cmd /c echo packer_boom 1>&2 && exit /b 3".to_string(),
            #[cfg(not(windows))]
            command: "echo packer_boom >&2; exit 3".to_string(),
        };
        let mut warnings = Vec::new();
        let pe = minimal_valid_pe64();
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

    #[test]
    fn packhdr_rejects_corrupted_non_pe_output() {
        let hook = PackHdrHook::from_command(
            #[cfg(windows)]
            "cmd /c echo not_a_pe > %1",
            #[cfg(not(windows))]
            "echo not_a_pe > %1",
        );
        let mut warnings = Vec::new();
        let err = run_pack_hdr_hook(minimal_valid_pe64(), &hook, None, &mut warnings)
            .expect_err("non-PE packhdr output must be rejected");
        assert!(matches!(err, CompileError::HookFailed { kind: "PackHdr", .. }));
    }
}
